#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <iterator>
#include <string>

enum class KmonDriverMetadata
{
    Unreported, Retained, Sequence, Generation, PreviousFailure, Window, Clock, Changed, Unavailable, Invalid, Count
};

// The discovery worker owns this fixed-size record. Nothing borrowed by
// a scanner outlives its call. Publish only the most recent closed pass.
class KmonDriverPassTiming
{
public:
    enum class Call : size_t { Modules, Directory, Backrefs, TypeList, Count };
    enum class Outcome { Returned, Cancelled, Faulted };

    void Start(uint64_t attempt, uint64_t tick) noexcept
    {
        *this = {};
        Attempt = attempt;
        Dispatch = tick;
        Last = tick;
        Open = true;
    }

    template<class Clock, class Operation>
    bool Measure(Call call, Clock clock, Operation operation)
    {
        if (!Open || Measuring || Count >= Calls.size() || static_cast<size_t>(call) != Count)
        {
            Invalid = true;
            return operation();
        }
        auto& interval = Calls[Count++];
        Measuring = true;
        interval.Begin = clock();
        Invalid = Invalid || interval.Begin < Last;
        const auto close = [&](const wchar_t* result)
        {
            interval.Result = result;
            interval.End = clock();
            Invalid = Invalid || interval.End < interval.Begin;
            Last = interval.End;
            Measuring = false;
        };
        bool ok = false;
        try
        {
            ok = operation();
        }
        catch (...)
        {
            close(L"fault");
            throw;
        }
        close(ok ? L"returned_true" : L"returned_false");
        return ok;
    }

    void NoteInventory(KmonDriverMetadata state) noexcept
    {
        if (Measuring && Count >= 3 && Count <= Calls.size())
        {
            Calls[Count - 1].Metadata = state;
        }
    }

    void Finish(uint64_t tick, Outcome outcome, bool valid) noexcept
    {
        Invalid = Invalid || !Open || Measuring || !valid || tick < Last;
        Open = false;
        Last = tick;
        Result = outcome;
    }

    std::wstring Json() const
    {
        if (!Attempt || Open || Invalid)
        {
            return L"null";
        }
        static constexpr const wchar_t* names[] = {L"modules", L"directory", L"backrefs", L"type_list"};
        static_assert(std::size(names) == static_cast<size_t>(Call::Count));
        static constexpr const wchar_t* states[] = {L"", L"retained", L"sequence", L"generation", L"previous_failure",
            L"window", L"clock", L"changed", L"unavailable", L"invalid"};
        static_assert(std::size(states) == static_cast<size_t>(KmonDriverMetadata::Count));
        const auto number = [](uint64_t value)
        {
            return L"\"" + std::to_wstring(value) + L"\"";
        };
        const auto result = Result == Outcome::Returned ? L"returned" :
            Result == Outcome::Cancelled ? L"cancelled" : L"faulted";
        std::wstring json = L"{\"attempt\":" + number(Attempt) + L",\"dispatch_ms\":" + number(Dispatch) +
            L",\"end_ms\":" + number(Last) + L",\"outcome\":\"" + result + L"\",\"calls\":[";
        uint64_t outside = Last - Dispatch;
        for (size_t i = 0; i < Count; ++i)
        {
            const auto& part = Calls[i];
            outside -= part.End - part.Begin;
            if (i)
            {
                json += L",";
            }
            json += L"{\"call\":\"";
            json += names[i];
            json += L"\",\"begin_ms\":" + number(part.Begin) + L",\"end_ms\":" + number(part.End) +
                L",\"result\":\"" + part.Result + L"\"";
            if (part.Metadata > KmonDriverMetadata::Unreported && part.Metadata < KmonDriverMetadata::Count)
            {
                json += L",\"metadata_state\":\"";
                json += states[static_cast<size_t>(part.Metadata)];
                json += L"\"";
            }
            json += L"}";
        }
        return json + L"],\"outside_calls_ms\":" + number(outside) + L"}";
    }

private:
    struct Interval
    {
        uint64_t Begin = 0;
        uint64_t End = 0;
        const wchar_t* Result = nullptr;
        KmonDriverMetadata Metadata = KmonDriverMetadata::Unreported;
    };
    std::array<Interval, static_cast<size_t>(Call::Count)> Calls{};
    size_t Count = 0;
    uint64_t Attempt = 0;
    uint64_t Dispatch = 0;
    uint64_t Last = 0;
    Outcome Result = Outcome::Returned;
    bool Open = false;
    bool Measuring = false;
    bool Invalid = false;
};
