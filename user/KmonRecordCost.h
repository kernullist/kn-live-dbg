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
        Prepare, StateLock, StateCopy, WatchLock, WatchCopy, Filter,
        RingPrepare, RingLock, RingPublish, RingDetach, RingUnlock, RingRetire,
        Probe, Encode, LogLock, Open, Write, Flush, LogReturn, Output, Return, Stages
    };
    enum Result : size_t { Filtered, Inactive, Closed, Failed, Written, Results };
    inline static constexpr const wchar_t* Names[Stages] = {
        L"prepare", L"state_lock", L"state_copy", L"watch_lock", L"watch_copy", L"filter",
        L"ring_prepare", L"ring_lock", L"ring_publish", L"ring_detach", L"ring_unlock", L"ring_retire",
        L"log_probe", L"encode", L"log_lock", L"log_open",
        L"write", L"flush", L"log_return", L"output", L"return"
    };
    inline static constexpr const wchar_t* Outcomes[Results] = {
        L"filtered", L"inactive", L"closed", L"failed", L"written"
    };
    std::array<std::optional<uint64_t>, Stages> End{};
    // These intervals partition Prepare. WatchWrite ends at Prepare
    // itself so neither the outer timeline nor the gap to StateLock moves.
    enum Part : size_t { Identity, Evidence, Classification, DisplayPolicy, WatchWrite, Parts };
    inline static constexpr const wchar_t* PartNames[Parts] = {
        L"identity", L"observation", L"classification", L"display_policy", L"watch_write"
    };
    std::array<std::optional<uint64_t>, WatchWrite> Boundaries{};
    void Split(Part part) noexcept
    {
        if (part < WatchWrite) { Boundaries[part] = ObservationPublicationNowUs(); }
    }
    const std::optional<uint64_t>& PartEnd(size_t i) const noexcept
    {
        return i == WatchWrite ? End[Prepare] : Boundaries[i];
    }

    // Only an owned trace samples the consumer thread. The CPU readings
    // bracket the whole call. Their extra wall time is recorded separately.
    struct ThreadSample
    {
        uint64_t StartUs = 0, FinishUs = 0;
        std::optional<uint64_t> Before, After;
        // Private trace only. The last store ends at the existing
        // Classification boundary, so the outer partition stays intact.
        std::optional<uint64_t> CategoryLookup, CategoryStored, MaliciousnessStored;
    };
    std::optional<ThreadSample> Cpu;

    Result Outcome = Filtered;
    uint64_t Sequence = 0;
    bool WatchSnapshot = false, Printed = false, FlushOk = false;

    void Mark(Stage step) noexcept { End[step] = ObservationPublicationNowUs(); }

    bool Ordered(uint64_t begin, uint64_t end) const noexcept
    {
        if (Cpu && (Cpu->StartUs > begin || Cpu->FinishUs < end ||
            (Cpu->Before && Cpu->After && *Cpu->After < *Cpu->Before))) { return false; }
        if (End[WatchLock].has_value() != WatchSnapshot || End[WatchCopy].has_value() != WatchSnapshot ||
            (Outcome == Filtered && !WatchSnapshot)) { return false; }
        uint64_t last = begin;
        for (size_t i = 0; i < Parts; ++i)
        {
            const auto& point = PartEnd(i);
            if (!point || *point < last) { return false; }
            last = *point;
        }
        if (Cpu && (!Cpu->CategoryLookup || !Cpu->CategoryStored || !Cpu->MaliciousnessStored ||
            *Cpu->CategoryLookup < *Boundaries[Evidence] || *Cpu->CategoryStored < *Cpu->CategoryLookup ||
            *Cpu->MaliciousnessStored < *Cpu->CategoryStored ||
            *Cpu->MaliciousnessStored > *Boundaries[Classification])) { return false; }
        for (size_t i = 0; i < Stages; ++i)
        {
            if (End[i])
            {
                if (*End[i] < last || *End[i] > end) { return false; }
                last = *End[i];
            }
            else if (i <= StateCopy || i == Filter || i == Return) { return false; }
        }
        if (*End[Return] != end || (Printed && !End[Output]) || (FlushOk && !End[Flush])) { return false; }
        if (Outcome == Filtered)
        {
            for (size_t i = RingPrepare; i < Return; ++i) { if (End[i]) { return false; } }
            return Sequence == 0;
        }
        if (!Sequence || !End[RingPrepare] || !End[RingLock] || !End[RingPublish] || !End[RingUnlock] ||
            End[RingDetach].has_value() != End[RingRetire].has_value() || !End[LogReturn] ||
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
        std::wstring parts;
        for (size_t i = 0; i < Parts; ++i)
        {
            if (!PartEnd(i)) { continue; }
            if (!parts.empty()) { parts += L","; }
            parts += mcpjson::Quote(PartNames[i]) + L":" + mcpjson::Quote(std::to_wstring(*PartEnd(i)));
        }
        std::wstring counter;
        if (Cpu)
        {
            const auto tick = [](const std::optional<uint64_t>& x) -> std::wstring
            { return x ? mcpjson::Quote(std::to_wstring(*x)) : L"null"; };
            counter = L",\"classification_ends_us\":{\"category_lookup\":" + tick(Cpu->CategoryLookup) +
                L",\"event_category\":" + tick(Cpu->CategoryStored) +
                L",\"maliciousness\":" + tick(Cpu->MaliciousnessStored) + L"}" +
                L",\"record_thread_cpu\":{\"start_us\":" + mcpjson::Quote(std::to_wstring(Cpu->StartUs)) +
                L",\"finish_us\":" + mcpjson::Quote(std::to_wstring(Cpu->FinishUs)) +
                L",\"before_100ns\":" + tick(Cpu->Before) + L",\"after_100ns\":" + tick(Cpu->After) + L"}";
        }
        return L"{\"log_state\":" + mcpjson::Quote(Outcomes[Outcome]) +
            L",\"event_sequence\":" + mcpjson::Quote(std::to_wstring(Sequence)) +
            L",\"watch_snapshot\":" + (WatchSnapshot ? L"true" : L"false") +
            L",\"print_queued\":" + (Printed ? L"true" : L"false") +
            L",\"flush_succeeded\":" + (End[Flush] ? (FlushOk ? L"true" : L"false") : L"null") +
            L",\"prepare_ends_us\":{" + parts + L"}" + counter +
            L",\"record_stage_ends_us\":{" + ticks + L"}}";
    }
};

struct KmonRecordTotals
{
    using Cost = KmonRecordCost;
    std::array<uint64_t, Cost::Stages> Samples{}, Elapsed{};
    std::array<uint64_t, Cost::Results> Outcomes{};
    std::array<uint64_t, Cost::Parts> PrepareUs{};
    uint64_t Measured = 0, Unavailable = 0, ThreadTicks = 0, BracketUs = 0;
    uint64_t Invalid = 0, Printed = 0, Flushed = 0;

    void Add(const Cost& c, uint64_t begin, uint64_t end)
    {
        if (!c.Ordered(begin, end)) { ++Invalid; return; }
        ++Outcomes[c.Outcome];
        Printed += c.Printed;
        Flushed += c.FlushOk;
        if (c.Cpu)
        {
            BracketUs += c.Cpu->FinishUs - c.Cpu->StartUs;
            if (c.Cpu->Before && c.Cpu->After)
            {
                ++Measured;
                ThreadTicks += *c.Cpu->After - *c.Cpu->Before;
            }
            else { ++Unavailable; }
        }
        uint64_t prior = begin;
        for (size_t i = 0; i < Cost::Parts; ++i)
        {
            const auto point = *c.PartEnd(i);
            PrepareUs[i] += point - prior;
            prior = point;
        }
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
        Measured += other.Measured;
        Unavailable += other.Unavailable;
        ThreadTicks += other.ThreadTicks;
        BracketUs += other.BracketUs;
        for (size_t i = 0; i < Cost::Parts; ++i) { PrepareUs[i] += other.PrepareUs[i]; }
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
        std::wstring result = L"{\"schema\":\"kn.record_cost.v4\",\"invalid_timelines\":" + n(Invalid) +
            L",\"print_queued\":" + n(Printed) + L",\"flush_succeeded\":" + n(Flushed) + L",\"log_states\":{";
        for (size_t i = 0; i < Cost::Results; ++i)
        {
            if (i) { result += L","; }
            result += mcpjson::Quote(Cost::Outcomes[i]) + L":" + n(Outcomes[i]);
        }
        result += L"},\"record_cpu_samples\":{\"measured\":" + n(Measured) +
            L",\"unavailable\":" + n(Unavailable) + L",\"elapsed_100ns\":" + n(ThreadTicks) +
            L",\"bracket_us\":" + n(BracketUs) + L"},\"prepare_parts\":{";
        for (size_t i = 0; i < Cost::Parts; ++i)
        {
            if (i) { result += L","; }
            result += mcpjson::Quote(Cost::PartNames[i]) + L":{\"samples\":" + n(Samples[Cost::Prepare]) +
                L",\"elapsed_us\":" + n(PrepareUs[i]) + L"}";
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
