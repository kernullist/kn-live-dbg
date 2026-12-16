#pragma once

#include "KmonCaptureScheduling.h"
#include "KmonRecordCost.h"
#include "ObservationPublicationClock.h"
#include <optional>
#include <vector>

constexpr size_t KmonDiagnosticCapacity = 512;
constexpr size_t KmonDiagnosticThrottle = 384;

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

// Elapsed time around RecordEvent is separate from queue removal. Retain
// individual calls only in owned self-tests that request a trace.
struct KmonDiagnosticRemoval
{
    uint64_t Ordinal = 0, Removed = 0, Begin = 0, End = 0;
    size_t Before = 0;
    KmonRecordCost Cost;
};

struct KmonDiagnosticBatch
{
    enum class Exit { Empty, Budget, Limit };
    Exit Reason = Exit::Empty;
    uint64_t Start = 0, Prepared = 0, End = 0, BudgetMs = 0;
    uint64_t Count = 0, CrossingCount = 0, RecordUs = 0;
    bool Shutdown = false, Final = false, Invalid = false;
    std::optional<uint64_t> FirstPop, LastEnd, CheckedMs;
    std::vector<KmonDiagnosticRemoval> Trace;
    KmonRecordTotals Records;

    void Add(const KmonDiagnosticRemoval& item, bool trace)
    {
        Invalid |= item.Before == 0 || item.Before > KmonDiagnosticCapacity ||
            item.Removed < LastEnd.value_or(Prepared) || item.Removed > item.Begin || item.Begin > item.End;
        if (!Count) { FirstPop = item.Removed; }
        LastEnd = item.End;
        ++Count;
        CrossingCount += item.Before == KmonDiagnosticThrottle;
        if (item.Begin <= item.End) { RecordUs += item.End - item.Begin; }
        Records.Add(item.Cost, item.Begin, item.End);
        if (trace) { Trace.push_back(item); }
    }

    bool Ordered(std::optional<uint64_t> previous) const noexcept
    {
        return !Invalid && (!previous || *previous <= Start) && Start <= Prepared && Prepared <= End &&
            LastEnd.value_or(Prepared) <= End && RecordUs <= End - Prepared &&
            Count <= KmonDiagnosticCapacity && (Count == KmonDiagnosticCapacity) == (Reason == Exit::Limit) &&
            (Reason == Exit::Limit ? !CheckedMs : CheckedMs && (*CheckedMs >= BudgetMs) == (Reason == Exit::Budget)) &&
            (!Final || Shutdown);
    }
};

using KmonDiagnosticTrace = std::vector<KmonDiagnosticBatch>;


struct KmonDiagnosticDrainStats
{
    uint64_t Calls = 0, Events = 0, Crossings = 0, Final = 0, Invalid = 0;
    uint64_t Empty = 0, Budget = 0, Limit = 0, Peak = 0, RecordUs = 0;
    KmonLatencyHistogram Gap, Setup, ToFirstPop, Recording, Duration;
    KmonRecordTotals Records;

    void Record(const KmonDiagnosticBatch& b, std::optional<uint64_t> previous)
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
        if (previous) { Gap.Add(b.Start - *previous); }
        Setup.Add(b.Prepared - b.Start);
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
            L",\"to_first_pop\":" + h(ToFirstPop) + L",\"record_calls\":" + h(Recording) +
            L",\"drain_elapsed\":" + h(Duration) + L",\"record_cost\":" + Records.Json() + L"}";
    }
};
