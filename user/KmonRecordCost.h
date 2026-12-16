#pragma once

#include "KmonCaptureScheduling.h"
#include "ObservationPublicationClock.h"
#include <array>
#include <optional>

// Optional endpoints are absent when the event never reaches that stage.
// Only the diagnostic consumer requests these per-event measurements.
struct KmonRecordCost
{
    enum Stage : size_t
    {
        Prepare, StateLock, StateCopy, WatchLock, WatchCopy, Filter, RingLock, RingStore,
        Probe, Encode, LogLock, Open, Write, Flush, LogReturn, Output, Return, Stages
    };
    enum Result : size_t { Filtered, Inactive, Closed, Failed, Written, Results };
    inline static constexpr const wchar_t* Names[Stages] = {
        L"prepare", L"state_lock", L"state_copy", L"watch_lock", L"watch_copy", L"filter",
        L"ring_lock", L"ring_store", L"log_probe", L"encode", L"log_lock", L"log_open",
        L"write", L"flush", L"log_return", L"output", L"return"
    };
    inline static constexpr const wchar_t* Outcomes[Results] = {
        L"filtered", L"inactive", L"closed", L"failed", L"written"
    };
    std::array<std::optional<uint64_t>, Stages> End{};
    Result Outcome = Filtered;
    uint64_t Sequence = 0;
    bool Printed = false, FlushOk = false;

    void Mark(Stage step) noexcept { End[step] = ObservationPublicationNowUs(); }

    bool Ordered(uint64_t begin, uint64_t end) const noexcept
    {
        uint64_t last = begin;
        for (size_t i = 0; i < Stages; ++i)
        {
            if (End[i])
            {
                if (*End[i] < last || *End[i] > end) { return false; }
                last = *End[i];
            }
            else if (i <= Filter || i == Return) { return false; }
        }
        if (*End[Return] != end || (Printed && !End[Output]) || (FlushOk && !End[Flush])) { return false; }
        if (Outcome == Filtered)
        {
            for (size_t i = RingLock; i < Return; ++i) { if (End[i]) { return false; } }
            return Sequence == 0;
        }
        if (!Sequence || !End[RingLock] || !End[RingStore] || !End[LogReturn] ||
            (End[Open] && !End[LogLock]) || (End[Write] && !End[Open]) ||
            (End[Flush] && Outcome != Written)) { return false; }
        if (Outcome == Inactive) { return End[Probe] && !End[Encode] && !End[LogLock]; }
        if (!End[Encode]) { return false; }
        if (Outcome == Closed) { return End[LogLock] && !End[Open]; }
        return Outcome == Failed || (Outcome == Written && End[Write]);
    }

    std::wstring Json() const
    {
        std::wstring ticks;
        for (size_t i = 0; i < Stages; ++i)
        {
            if (!End[i]) { continue; }
            if (!ticks.empty()) { ticks += L","; }
            ticks += mcpjson::Quote(Names[i]) + L":" + mcpjson::Quote(std::to_wstring(*End[i]));
        }
        return L"{\"log_state\":" + mcpjson::Quote(Outcomes[Outcome]) +
            L",\"event_sequence\":" + mcpjson::Quote(std::to_wstring(Sequence)) +
            L",\"print_queued\":" + (Printed ? L"true" : L"false") +
            L",\"flush_succeeded\":" + (End[Flush] ? (FlushOk ? L"true" : L"false") : L"null") +
            L",\"record_stage_ends_us\":{" + ticks + L"}}";
    }
};

struct KmonRecordTotals
{
    using Cost = KmonRecordCost;
    std::array<uint64_t, Cost::Stages> Samples{}, Elapsed{};
    std::array<uint64_t, Cost::Results> Outcomes{};
    uint64_t Invalid = 0, Printed = 0, Flushed = 0;

    void Add(const Cost& c, uint64_t begin, uint64_t end)
    {
        if (!c.Ordered(begin, end)) { ++Invalid; return; }
        ++Outcomes[c.Outcome];
        Printed += c.Printed;
        Flushed += c.FlushOk;
        uint64_t last = begin;
        for (size_t i = 0; i < Cost::Stages; ++i)
        {
            if (!c.End[i]) { continue; }
            ++Samples[i];
            Elapsed[i] += *c.End[i] - last;
            last = *c.End[i];
        }
    }

    void Merge(const KmonRecordTotals& other)
    {
        Invalid += other.Invalid;
        Printed += other.Printed;
        Flushed += other.Flushed;
        for (size_t i = 0; i < Cost::Results; ++i) { Outcomes[i] += other.Outcomes[i]; }
        for (size_t i = 0; i < Cost::Stages; ++i)
        {
            Samples[i] += other.Samples[i];
            Elapsed[i] += other.Elapsed[i];
        }
    }

    std::wstring Json() const
    {
        const auto n = [](uint64_t x) { return mcpjson::Quote(std::to_wstring(x)); };
        std::wstring result = L"{\"schema\":\"kn.record_cost.v1\",\"invalid_timelines\":" + n(Invalid) +
            L",\"print_queued\":" + n(Printed) + L",\"flush_succeeded\":" + n(Flushed) + L",\"log_states\":{";
        for (size_t i = 0; i < Cost::Results; ++i)
        {
            if (i) { result += L","; }
            result += mcpjson::Quote(Cost::Outcomes[i]) + L":" + n(Outcomes[i]);
        }
        result += L"},\"record_stages\":{";
        for (size_t i = 0; i < Cost::Stages; ++i)
        {
            if (i) { result += L","; }
            result += mcpjson::Quote(Cost::Names[i]) + L":{\"samples\":" + n(Samples[i]) +
                L",\"elapsed_us\":" + n(Elapsed[i]) + L"}";
        }
        return result + L"}}";
    }
};
